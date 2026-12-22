//! Desired-конфигурация экспериментальных функций обхода и безопасные
//! предупреждения о fallback.
//!
//! Флаги хранятся только daemon-side в ProgramData
//! (`experimental_bypass.json`), а не в `UiSettingsConfig` и не в
//! `run_state.json`. Отсутствующий, повреждённый, слишком большой или
//! перенаправленный через reparse point конфиг fail-closed превращается в
//! оба `false` и не роняет daemon.

use std::io::Read;
use std::path::{Path, PathBuf};

use shared::ExperimentalBypassConfig;

use crate::error::{DaemonError, Result};
use crate::paths;

/// Имя файла desired-настроек в ProgramData.
pub const CONFIG_FILE: &str = "experimental_bypass.json";

/// Верхняя граница размера конфига: два bool не нуждаются в большом файле.
pub const MAX_CONFIG_BYTES: u64 = 4096;

/// Экспериментальная функция, к которой относится fallback-предупреждение.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExperimentalFeature {
    GeneralRotation,
    GoogleVideoShadow,
}

impl ExperimentalFeature {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeneralRotation => "general_rotation",
            Self::GoogleVideoShadow => "googlevideo_shadow",
        }
    }
}

/// Безопасная enum-причина, по которой включённая функция не применилась.
///
/// В журнал и UI попадает только этот код: без hostname, IP, payload, путей
/// запроса и свободного текста ошибок Lua.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureFallbackReason {
    LuaUnavailable,
    LuaStale,
    InsufficientCandidates,
    BaseNotGeneral,
    CandidateSelectionFailed,
    NameConflict,
    GoogleVideoProfileMissing,
    PreparationFailed,
    ArgsTooLong,
}

impl FeatureFallbackReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LuaUnavailable => "lua_unavailable",
            Self::LuaStale => "lua_stale",
            Self::InsufficientCandidates => "insufficient_candidates",
            Self::BaseNotGeneral => "base_not_general",
            Self::CandidateSelectionFailed => "candidate_selection_failed",
            Self::NameConflict => "name_conflict",
            Self::GoogleVideoProfileMissing => "googlevideo_profile_missing",
            Self::PreparationFailed => "preparation_failed",
            Self::ArgsTooLong => "args_too_long",
        }
    }
}

/// Структурированное предупреждение о fallback одной функции.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureWarning {
    pub feature: ExperimentalFeature,
    pub reason: FeatureFallbackReason,
}

impl FeatureWarning {
    pub const fn new(feature: ExperimentalFeature, reason: FeatureFallbackReason) -> Self {
        Self { feature, reason }
    }

    /// Короткий безопасный текст для уведомления GUI.
    pub const fn message(self) -> &'static str {
        match (self.feature, self.reason) {
            (
                ExperimentalFeature::GeneralRotation,
                FeatureFallbackReason::LuaUnavailable | FeatureFallbackReason::LuaStale,
            ) => "Lua-ротация не применилась: файл Lua недоступен или устарел",
            (
                ExperimentalFeature::GeneralRotation,
                FeatureFallbackReason::InsufficientCandidates,
            ) => "Lua-ротация не применилась: недостаточно измеренных кандидатов Топ-4",
            (ExperimentalFeature::GeneralRotation, FeatureFallbackReason::BaseNotGeneral) => {
                "Lua-ротация не применилась: базовая стратегия не является General TCP"
            }
            (
                ExperimentalFeature::GoogleVideoShadow,
                FeatureFallbackReason::LuaUnavailable | FeatureFallbackReason::LuaStale,
            ) => "Shadow-монитор googlevideo не применился: файл Lua недоступен или устарел",
            (
                ExperimentalFeature::GoogleVideoShadow,
                FeatureFallbackReason::GoogleVideoProfileMissing,
            ) => {
                "Shadow-монитор googlevideo не применился: в стратегии нет GoogleVideoTcp-профиля"
            }
            (ExperimentalFeature::GeneralRotation, _) => {
                "Lua-ротация не применилась; запущена базовая стратегия без изменений"
            }
            (ExperimentalFeature::GoogleVideoShadow, _) => {
                "Shadow-монитор googlevideo не применился; обход запущен без изменений"
            }
        }
    }
}

/// Путь к desired-конфигу в ProgramData.
pub fn config_path() -> Result<PathBuf> {
    Ok(paths::data_dir()?.join(CONFIG_FILE))
}

/// Загружает desired-конфиг; любая проблема файла даёт оба флага `false`.
pub fn load() -> ExperimentalBypassConfig {
    match config_path() {
        Ok(path) => load_from_path(&path),
        Err(_) => ExperimentalBypassConfig::default(),
    }
}

/// Загружает конфиг из явного пути (точка для тестов).
///
/// Родительский каталог и сам файл не должны быть reparse point: daemon
/// работает как SYSTEM и не читает перенаправленный конфиг.
pub fn load_from_path(path: &Path) -> ExperimentalBypassConfig {
    let parent = parent_dir(path);
    let _parent_guard = match shared::security::open_directory_no_reparse(parent) {
        Ok(Some(guard)) => guard,
        Ok(None) => return ExperimentalBypassConfig::default(),
        Err(_) => {
            tracing::warn!(
                reason = "config_parent_reparse_or_unreadable",
                "experimental bypass config ignored"
            );
            return ExperimentalBypassConfig::default();
        }
    };

    let mut file = match shared::security::open_regular_file_no_reparse(path) {
        Ok(Some(file)) => file,
        Ok(None) => return ExperimentalBypassConfig::default(),
        Err(_) => {
            tracing::warn!(
                reason = "config_reparse_or_unreadable",
                "experimental bypass config ignored"
            );
            return ExperimentalBypassConfig::default();
        }
    };

    match file.metadata() {
        Ok(metadata) if metadata.len() > MAX_CONFIG_BYTES => {
            tracing::warn!(
                reason = "config_oversized",
                "experimental bypass config ignored"
            );
            return ExperimentalBypassConfig::default();
        }
        Ok(_) => {}
        Err(_) => {
            tracing::warn!(
                reason = "config_unreadable",
                "experimental bypass config ignored"
            );
            return ExperimentalBypassConfig::default();
        }
    }

    let mut bytes = Vec::new();
    if file
        .by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_CONFIG_BYTES
    {
        tracing::warn!(
            reason = "config_oversized_or_unreadable",
            "experimental bypass config ignored"
        );
        return ExperimentalBypassConfig::default();
    }

    match serde_json::from_slice::<ExperimentalBypassConfig>(&bytes) {
        Ok(config) => config,
        Err(_) => {
            tracing::warn!(
                reason = "config_corrupt",
                "experimental bypass config ignored"
            );
            ExperimentalBypassConfig::default()
        }
    }
}

/// Сохраняет desired-конфиг атомарно в ProgramData.
pub fn save(config: &ExperimentalBypassConfig) -> Result<()> {
    save_to_path(&config_path()?, config)
}

/// Сохраняет конфиг по явному пути (точка для тестов).
///
/// Существующий reparse point не заменяется молча и не пишется насквозь:
/// сохранение честно завершается ошибкой, а прежнее desired-состояние в
/// памяти daemon вызывающий код не меняет.
pub fn save_to_path(path: &Path, config: &ExperimentalBypassConfig) -> Result<()> {
    let parent = parent_dir(path);
    let _parent_guard = shared::security::open_directory_no_reparse(parent)
        .map_err(|_| {
            DaemonError::Sync(
                "каталог конфигурации экспериментальных функций недоступен или является ссылкой"
                    .into(),
            )
        })?
        .ok_or_else(|| {
            DaemonError::Sync("каталог конфигурации экспериментальных функций отсутствует".into())
        })?;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if shared::security::metadata_is_reparse(&metadata) => {
            return Err(DaemonError::Sync(
                "конфигурация экспериментальных функций является ссылкой".into(),
            ));
        }
        Ok(metadata) if metadata.is_dir() => {
            return Err(DaemonError::Sync(
                "конфигурация экспериментальных функций является каталогом".into(),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let bytes = serde_json::to_vec_pretty(config).map_err(|e| {
        DaemonError::Manifest(format!("experimental_bypass.json: {e}"))
    })?;
    crate::atomic_write::write(path, &bytes)
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "otd-experimental-{name}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn missing_config_is_fail_closed() {
        let dir = temp_dir("missing");
        assert_eq!(
            load_from_path(&dir.join(CONFIG_FILE)),
            ExperimentalBypassConfig::default()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_and_oversized_configs_are_fail_closed() {
        let dir = temp_dir("corrupt");
        let path = dir.join(CONFIG_FILE);

        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(load_from_path(&path), ExperimentalBypassConfig::default());

        std::fs::write(&path, vec![b' '; (MAX_CONFIG_BYTES + 1) as usize]).unwrap();
        assert_eq!(load_from_path(&path), ExperimentalBypassConfig::default());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn partial_config_defaults_missing_flag_to_false() {
        let dir = temp_dir("partial");
        let path = dir.join(CONFIG_FILE);
        std::fs::write(&path, br#"{"general_rotation_pilot":true}"#).unwrap();

        assert_eq!(
            load_from_path(&path),
            ExperimentalBypassConfig {
                general_rotation_pilot: true,
                googlevideo_shadow: false,
            }
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_load_roundtrip_leaves_no_tmp_file() {
        let dir = temp_dir("roundtrip");
        let path = dir.join(CONFIG_FILE);
        let config = ExperimentalBypassConfig {
            general_rotation_pilot: true,
            googlevideo_shadow: true,
        };

        save_to_path(&path, &config).unwrap();
        assert_eq!(load_from_path(&path), config);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![CONFIG_FILE.to_string()]);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn load_rejects_reparse_parent() {
        use std::os::windows::fs::symlink_dir;

        let root = temp_dir("reparse-parent");
        let target = root.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(
            target.join(CONFIG_FILE),
            br#"{"general_rotation_pilot":true,"googlevideo_shadow":true}"#,
        )
        .unwrap();
        let link = root.join("link");
        if symlink_dir(&target, &link).is_err() {
            std::fs::remove_dir_all(root).unwrap();
            return;
        }

        assert_eq!(
            load_from_path(&link.join(CONFIG_FILE)),
            ExperimentalBypassConfig::default()
        );

        let _ = shared::security::remove_reparse_point(&link);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn save_rejects_reparse_target_without_touching_it() {
        use std::os::windows::fs::symlink_file;

        let root = temp_dir("reparse-target");
        let target = root.join("target.json");
        std::fs::write(&target, b"original").unwrap();
        let link = root.join(CONFIG_FILE);
        if symlink_file(&target, &link).is_err() {
            std::fs::remove_dir_all(root).unwrap();
            return;
        }

        let result = save_to_path(
            &link,
            &ExperimentalBypassConfig {
                general_rotation_pilot: true,
                googlevideo_shadow: false,
            },
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        let _ = shared::security::remove_reparse_point(&link);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn warning_message_is_safe_enum_text() {
        let warning = FeatureWarning::new(
            ExperimentalFeature::GoogleVideoShadow,
            FeatureFallbackReason::GoogleVideoProfileMissing,
        );
        assert_eq!(warning.feature.as_str(), "googlevideo_shadow");
        assert_eq!(warning.reason.as_str(), "googlevideo_profile_missing");
        assert!(!warning.message().contains("googlevideo.com"));
    }
}
